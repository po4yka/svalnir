use objc2::{
    DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send,
    rc::Retained,
    runtime::{NSObject, NSObjectProtocol, ProtocolObject},
};
use objc2_foundation::{NSInteger, NSString, NSURL};
use objc2_quick_look_ui::{QLPreviewItem, QLPreviewPanel, QLPreviewPanelDataSource};
use std::{cell::RefCell, path::Path};

struct SourceIvars {
    url: Retained<NSURL>,
}

define_class!(
    // SAFETY: `NSObject` has no subclassing requirements; the class is main-thread only, and `new` sets the ivars before `init`.
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    #[ivars = SourceIvars]
    struct PreviewSource;

    // SAFETY: `NSObjectProtocol` has no requirement beyond `NSObject`.
    unsafe impl NSObjectProtocol for PreviewSource {}

    // SAFETY: the two methods have the signatures of `QLPreviewPanelDataSource`, and the panel calls them on the main thread.
    unsafe impl QLPreviewPanelDataSource for PreviewSource {
        #[unsafe(method(numberOfPreviewItemsInPreviewPanel:))]
        fn number_of_items(&self, _panel: Option<&QLPreviewPanel>) -> NSInteger {
            1
        }

        #[unsafe(method_id(previewPanel:previewItemAtIndex:))]
        fn item_at(
            &self,
            _panel: Option<&QLPreviewPanel>,
            _index: NSInteger,
        ) -> Option<Retained<ProtocolObject<dyn QLPreviewItem>>> {
            Some(ProtocolObject::from_retained(self.ivars().url.clone()))
        }
    }
);

impl PreviewSource {
    fn new(mtm: MainThreadMarker, url: Retained<NSURL>) -> Retained<Self> {
        let this = Self::alloc(mtm).set_ivars(SourceIvars { url });
        // SAFETY: `init` of `NSObject` takes no argument and returns the initialized object.
        unsafe { msg_send![super(this), init] }
    }
}

thread_local! {
    static SOURCE: RefCell<Option<Retained<PreviewSource>>> = const { RefCell::new(None) };
}

pub(super) fn show(path: &Path) -> Result<(), String> {
    let Some(mtm) = MainThreadMarker::new() else {
        return Err("Quick Look opens only on the main thread".to_owned());
    };
    let Some(text) = path.to_str() else {
        return Err(format!("{} is not valid UTF-8", path.display()));
    };
    let url: Retained<NSURL> = NSURL::fileURLWithPath(&NSString::from_str(text));
    // SAFETY: the marker shows that this is the main thread, as the shared panel requires.
    let panel: Retained<QLPreviewPanel> = unsafe { QLPreviewPanel::sharedPreviewPanel(mtm) }
        .ok_or_else(|| "the system gave no Quick Look panel".to_owned())?;
    panel.makeKeyAndOrderFront(None);
    let source: Retained<PreviewSource> = PreviewSource::new(mtm, url);
    // SAFETY: the panel keeps a weak reference; `SOURCE` keeps the source alive until the next preview replaces it.
    unsafe { panel.setDataSource(Some(ProtocolObject::from_ref(&*source))) };
    let previous: Option<Retained<PreviewSource>> = SOURCE.with(|slot| slot.replace(Some(source)));
    drop(previous);
    // SAFETY: the data source is set and alive, and this is the main thread.
    unsafe { panel.reloadData() };
    Ok(())
}
